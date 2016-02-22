
# Tutorial (Part 1): Visualizing Attacks on a Honey Pot

In this first part, we:
1. Import Graphistry and load a CSV of log entries
2. Visualize it as a graph by treating each row as an edge
3. Color edges using a categorical palette based on the kind of alert
4. Create a nodes table to control node sizes and colors


    import pandas
    import graphistry
    
    # You can also set your API key once for all in the enviroment variable "GRAPHISTRY_API_KEY".
    graphistry.register(key='<email pygraphistry@graphistry.com to get a key>')

### Load data with Pandas


    logs = pandas.read_csv('../../rawdata/honeypot.csv')
    logs[:3] # Show the first three rows of the loaded dataframe




<div>
<table border="1" class="dataframe">
  <thead>
    <tr style="text-align: right;">
      <th></th>
      <th>attackerIP</th>
      <th>victimIP</th>
      <th>victimPort</th>
      <th>vulnName</th>
      <th>count</th>
      <th>time(max)</th>
      <th>time(min)</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th>0</th>
      <td>1.235.32.141</td>
      <td>172.31.14.66</td>
      <td>139</td>
      <td>MS08067 (NetAPI)</td>
      <td>6</td>
      <td>1421433577</td>
      <td>1421422669</td>
    </tr>
    <tr>
      <th>1</th>
      <td>105.157.235.22</td>
      <td>172.31.14.66</td>
      <td>445</td>
      <td>MS08067 (NetAPI)</td>
      <td>4</td>
      <td>1422497735</td>
      <td>1422494755</td>
    </tr>
    <tr>
      <th>2</th>
      <td>105.186.127.152</td>
      <td>172.31.14.66</td>
      <td>445</td>
      <td>MS04011 (LSASS)</td>
      <td>1</td>
      <td>1419965960</td>
      <td>1419965960</td>
    </tr>
  </tbody>
</table>
</div>



Dates in `time(max)` and `time(min)` are unix timestamps. Pandas helps parse them.


    logs['time(max)'] = pandas.to_datetime(logs['time(max)'], unit='s')
    logs['time(min)'] = pandas.to_datetime(logs['time(min)'], unit='s')
    logs[:3]




<div>
<table border="1" class="dataframe">
  <thead>
    <tr style="text-align: right;">
      <th></th>
      <th>attackerIP</th>
      <th>victimIP</th>
      <th>victimPort</th>
      <th>vulnName</th>
      <th>count</th>
      <th>time(max)</th>
      <th>time(min)</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th>0</th>
      <td>1.235.32.141</td>
      <td>172.31.14.66</td>
      <td>139</td>
      <td>MS08067 (NetAPI)</td>
      <td>6</td>
      <td>2015-01-16 18:39:37</td>
      <td>2015-01-16 15:37:49</td>
    </tr>
    <tr>
      <th>1</th>
      <td>105.157.235.22</td>
      <td>172.31.14.66</td>
      <td>445</td>
      <td>MS08067 (NetAPI)</td>
      <td>4</td>
      <td>2015-01-29 02:15:35</td>
      <td>2015-01-29 01:25:55</td>
    </tr>
    <tr>
      <th>2</th>
      <td>105.186.127.152</td>
      <td>172.31.14.66</td>
      <td>445</td>
      <td>MS04011 (LSASS)</td>
      <td>1</td>
      <td>2014-12-30 18:59:20</td>
      <td>2014-12-30 18:59:20</td>
    </tr>
  </tbody>
</table>
</div>



### Minimal Graph

To create a graph, we bind the columns `attackerIP` and `victimIP` to indicate the start/end of edges. The result is a graph of IPs connected by log entries.

```python
plotter = graphistry.bind(source='attackerIP', destination='victimIP')
plotter.plot(logs)
```


<iframe id="e68fff83-c75f-46eb-ad25-ee93f4fbed91" src="https://staging-secure.graphistry.com/graph/graph.html?dataset=s3://graphistry.data/pygraphistry/efe8ed2f90e51ffab577d6e3cb8ebddb/dataset.json&type=jsonMeta&viztoken=21a15065cc8ca7a2604a300f490e457e1bd90058&usertag=8e721f2c-pygraphistry-0.9.19&splashAfter=1456184389&info=true" style="width:100%; height:500px; border: 1px solid #DDD"></iframe><script>
            $("#e68fff83-c75f-46eb-ad25-ee93f4fbed91").bind('mousewheel', function(e) {
                e.preventDefault();
            });
        </script>



### Coloring edges by Vulnerabilities

We compute desired edge colors by creating a new column (`ecolor`) by assigning each vulnerability name to a different color code. We then tell the plotter to override the default edge coloring by binding our data to the attribute `edge_color`. 

See the list of color codes at http://graphistry.com/api/api0.9.2.html#extendedpalette

```python
vulnerabilityToColorCode = {vulnName: idx for idx, vulnName in enumerate(logs.vulnName.unique())}
vulnerabilityToColorCode
```


<pre>
{'DCOM Vulnerability': 7,
'HTTP Vulnerability': 8,
'IIS Vulnerability': 3,
'MS04011 (LSASS)': 1,
'MS08067 (NetAPI)': 0,
'MYDOOM Vulnerability': 4,
'MaxDB Vulnerability': 2,
'SYMANTEC Vulnerability': 5,
'TIVOLI Vulnerability': 6}
</pre>


```python
edges = logs.copy() # Copy the original data to avoid unintended modifications.
#Set an edge's color to the value in the vulnerability lookup table
edges['ecolor'] = edges.vulnName.map(lambda vulnName: vulnerabilityToColorCode[vulnName])
edges[:3]
```


<div>
<table border="1" class="dataframe">
  <thead>
    <tr style="text-align: right;">
      <th></th>
      <th>attackerIP</th>
      <th>victimIP</th>
      <th>victimPort</th>
      <th>vulnName</th>
      <th>count</th>
      <th>time(max)</th>
      <th>time(min)</th>
      <th>ecolor</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th>0</th>
      <td>1.235.32.141</td>
      <td>172.31.14.66</td>
      <td>139</td>
      <td>MS08067 (NetAPI)</td>
      <td>6</td>
      <td>2015-01-16 18:39:37</td>
      <td>2015-01-16 15:37:49</td>
      <td>0</td>
    </tr>
    <tr>
      <th>1</th>
      <td>105.157.235.22</td>
      <td>172.31.14.66</td>
      <td>445</td>
      <td>MS08067 (NetAPI)</td>
      <td>4</td>
      <td>2015-01-29 02:15:35</td>
      <td>2015-01-29 01:25:55</td>
      <td>0</td>
    </tr>
    <tr>
      <th>2</th>
      <td>105.186.127.152</td>
      <td>172.31.14.66</td>
      <td>445</td>
      <td>MS04011 (LSASS)</td>
      <td>1</td>
      <td>2014-12-30 18:59:20</td>
      <td>2014-12-30 18:59:20</td>
      <td>1</td>
    </tr>
  </tbody>
</table>
</div>




    # Finally, add the binding of ecolor to edge colors and plot
    plotter = plotter.bind(edge_color='ecolor')
    plotter.plot(edges)





<iframe id="81bf6ecf-546a-4049-bd31-d5bd4dfbe86d" src="https://staging-secure.graphistry.com/graph/graph.html?dataset=s3://graphistry.data/pygraphistry/61d23571f360a99d1c94593659bd40c7/dataset.json&type=jsonMeta&viztoken=d0fb6f31ffd7f3d8c2132df3bc7d3cf726ef5e48&usertag=8e721f2c-pygraphistry-0.9.19&splashAfter=1456184394&info=true" style="width:100%; height:500px; border: 1px solid #DDD"></iframe><script>
            $("#81bf6ecf-546a-4049-bd31-d5bd4dfbe86d").bind('mousewheel', function(e) {
                e.preventDefault();
            });
        </script>



## Controlling Node Attributes by Creating a Node Table

To set the size and colors of nodes we need to create a node table where each node is represented by a row.

1. We gather a list of all nodes by concatenating the unique values of the `source` and `destination` columns of the edge table. This lists our node identifiers and will be the fist column of the node table.
2. Then we add an additional column to the node table for each visual attribute such as color or size.
3. Finally, we tell the plotter what to bind as the node identifier column and for any desired visual attributes.

We proceed in a few steps: collect all attacker IPs and color them red, collect all victim IPs and color them yellow, and then concatenate the IPs together into one table.


    #Create the table of attackers. Our node identifier column will be called "IP".
    attackers = edges.attackerIP.to_frame('IP')
    attackers['type'] = 'attacker'
    attackers['pcolor'] = 67006  #red
    attackers[:3]




<div>
<table border="1" class="dataframe">
  <thead>
    <tr style="text-align: right;">
      <th></th>
      <th>IP</th>
      <th>type</th>
      <th>pcolor</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th>0</th>
      <td>1.235.32.141</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
    <tr>
      <th>1</th>
      <td>105.157.235.22</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
    <tr>
      <th>2</th>
      <td>105.186.127.152</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
  </tbody>
</table>
</div>




    # Sames steps but for victims (destinations)
    victims = edges.victimIP.to_frame('IP')
    victims['type'] = 'victim'
    victims['pcolor'] = 67001  #yellow
    victims[:3]




<div>
<table border="1" class="dataframe">
  <thead>
    <tr style="text-align: right;">
      <th></th>
      <th>IP</th>
      <th>type</th>
      <th>pcolor</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th>0</th>
      <td>172.31.14.66</td>
      <td>victim</td>
      <td>67001</td>
    </tr>
    <tr>
      <th>1</th>
      <td>172.31.14.66</td>
      <td>victim</td>
      <td>67001</td>
    </tr>
    <tr>
      <th>2</th>
      <td>172.31.14.66</td>
      <td>victim</td>
      <td>67001</td>
    </tr>
  </tbody>
</table>
</div>




    #Combine the two tables
    #If an IP is both an attacker and a victim, prioritize coloring it as an attacker
    nodes = pandas.concat([attackers, victims], ignore_index=True).drop_duplicates('IP')
    nodes[:4]




<div>
<table border="1" class="dataframe">
  <thead>
    <tr style="text-align: right;">
      <th></th>
      <th>IP</th>
      <th>type</th>
      <th>pcolor</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <th>0</th>
      <td>1.235.32.141</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
    <tr>
      <th>1</th>
      <td>105.157.235.22</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
    <tr>
      <th>2</th>
      <td>105.186.127.152</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
    <tr>
      <th>3</th>
      <td>105.227.98.90</td>
      <td>attacker</td>
      <td>67006</td>
    </tr>
  </tbody>
</table>
</div>



```python
# We can now pass both the edge and node tables to "plot".
plotter.bind(node='IP', point_color='pcolor').plot(edges, nodes)
```





<iframe id="3b55e55d-4e80-48da-a2c1-f591b358579e" src="https://staging-secure.graphistry.com/graph/graph.html?dataset=s3://graphistry.data/pygraphistry/b80dce36457ebf0ca3c5611ef08b096b/dataset.json&type=jsonMeta&viztoken=5bf01da3d7f6af73ba4c58098aa98b8683f8cdbc&usertag=8e721f2c-pygraphistry-0.9.19&splashAfter=1456184399&info=true" style="width:100%; height:500px; border: 1px solid #DDD"></iframe><script>
            $("#3b55e55d-4e80-48da-a2c1-f591b358579e").bind('mousewheel', function(e) {
                e.preventDefault();
            });
        </script>



## Exploring Graphs Interactively: Summarize, Filter, Drill Down, and Compare

Within the visualization, you can now filter and drill down into the graph. 

For cool results, try to:

* Open the histogram panel, and add histograms for `victimPort`, `vulnName`, and `count`. By selecting a region of a histogram or clicking on a bar, you can filter the graph. For instance, we see that though the NetApi vulnerability is the biggest bar and therefore the most common vulnerability. By clicking on its bar and filtering to only those, we see that is only present in the big cluster of attacks again IP 172.31.14.66. (Click again to remove the filter.)


* With the histogram panel open, click on data brush and then lasso a selection on the graph. The histograms highlight the subset of nodes under the selection. You can drag the data brush selection to compare different subgraphs. For example, we see that the the attackers did not find many vulnerabilities in the smaller part of the honeypot.

#### Going Further

In the next part of the tutorial, we show
1. Creating multiple graph views of the same data
2. Aggregating multi-edges into bundles